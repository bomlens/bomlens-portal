# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The libraries of a source match as decisions leave them.

The engine's ``apply`` knows the components of its SBOM only. Portal stores more
of a match than that (:mod:`tasks.source_match_result`): what the SBOM lost for
having another's package URL, the licences of a match on a declared package, and
libraries a declared package's name hides. So the scan's own steps run once more
on the engine's files, with what the decisions change done before any two of them
are joined: what goes is left out, a version is another one, and a library that
the engine does not list is put in, from the same files as the engine would.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

from integrations.bomlens.contract import (
    ROLE_MATCH_REVIEW_QUEUE,
    ROLE_SBOM_CYCLONEDX,
    BomLensContractError,
    EngineResult,
    load_manifest,
    read_output,
    storable_text,
)
from models.source_match import ITEM_GROUP
from services import sbom_component_walk
from services.dependency_scope import EXCLUDED_SCOPE, EXEMPT_PURL_PREFIX
from services.purl_build import purl_without_version
from services.sbom_conformance import sanitize_jsonb_text
from services.source_match import SameAddress
from services.source_match_premises import Changes
from tasks.bomlens_result import sbom_for_persistence
from tasks.scan_source import _purl_pinned_to_version
from tasks.source_match_before import Before
from tasks.source_match_result import (
    MatchedLibrary,
    answered_name,
    complete_libraries,
    is_matched,
    recognised_libraries,
    service_answers,
    split_matched,
)
from tasks.stage1_license_names import restore_listed_names

#: What the engine puts on a library that a source match found.
MATCHED_PROPERTY: Final = {"name": "bomlens:identifiedBy", "value": "scanoss"}


def library_key(name: Any) -> str:
    """The name of a library as the review's items have it."""
    return storable_text(str(name if isinstance(name, str) else "").lower())


def _stored(version: str | None) -> str | None:
    """A version as the evidence has it."""
    return None if version is None else storable_text(version)


@dataclass(frozen=True)
class MatchFiles:
    """What the scan worked its libraries out from."""

    #: As the engine wrote it.
    sbom: dict[str, Any]
    #: As Portal stores it.
    stored: dict[str, Any]
    listed: tuple[dict[str, Any], ...]
    answers: dict[str, Any] | None
    names: tuple[Any, ...]
    #: The items of the review as the engine wrote them.
    queue: tuple[dict[str, Any], ...] = ()


def read_files(folder: Path, before: Before) -> MatchFiles:
    result = load_manifest(folder)
    output = result.output(ROLE_SBOM_CYCLONEDX)
    if output is None:
        raise BomLensContractError("the kept result has no SBOM")
    sbom = read_output(folder, output).document
    stored, _ = sbom_for_persistence(sbom, container_image=False)
    return MatchFiles(
        sbom=sbom,
        stored=restore_listed_names(stored, before.stage1_names),
        listed=tuple(recognised_libraries(result, folder)),
        answers=service_answers(result, folder),
        names=before.names,
        queue=_queue(result, folder),
    )


def _queue(result: EngineResult, folder: Path) -> tuple[dict[str, Any], ...]:
    output = result.output(ROLE_MATCH_REVIEW_QUEUE)
    items = None if output is None else read_output(folder, output).document.get("items")
    return tuple(i for i in items if isinstance(i, dict)) if isinstance(items, list) else ()


def _components(sbom: Mapping[str, Any]) -> list[Any]:
    components = sbom.get("components")
    return components if isinstance(components, list) else []


def _address(component: Mapping[str, Any]) -> str | None:
    purl = component.get("purl")
    return purl_without_version(purl).casefold() if isinstance(purl, str) and purl else None


def _in_their_place(
    left_out: Iterable[dict[str, Any]],
    kept: Iterable[Any],
    listed: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    """The SBOM keeps one library of a package URL. Without that one it would have
    had the next, which the match's own list still has."""
    free = {_address(component) for component in left_out} - {None}
    free -= {_address(c) for c in kept if isinstance(c, dict)}
    found = []
    for component in listed:
        address = _address(component)
        if address in free:
            free.discard(address)
            found.append(component)
    return found


def _corrected(component: dict[str, Any], changes: Changes) -> dict[str, Any]:
    """``component`` with its version after the decisions. A package URL that has one
    gets the new one, as the engine does it."""
    version = changes.versions.get(library_key(component.get("name")))
    if version is None:
        return component
    found = re.match(r"^([^?#]*)@[^@/?#]*([?#].*)?$", str(component.get("purl") or ""))
    if found is None:
        return {**component, "version": version}
    pinned = quote(version, safe=".-_+~")
    return {**component, "version": version, "purl": f"{found[1]}@{pinned}{found[2] or ''}"}


def _of_item(item: Mapping[str, Any]) -> dict[str, Any]:
    """The component the engine makes of an item of its queue."""
    versions = item.get("versions") or {}
    component = {
        "type": "library",
        "name": item["name"],
        "version": next(iter(versions)) if len(versions) == 1 else None,
        "purl": item.get("purl") or None,
        "licenses": [{"license": {"name": name}} for name in item.get("licenses") or ()],
        "properties": [
            MATCHED_PROPERTY,
            {"name": "bomlens:scanoss:files", "value": str(len(item["files"]))},
        ],
    }
    return {key: value for key, value in component.items() if value}


def _of_file(file: Mapping[str, Any]) -> dict[str, Any]:
    """An item of a library that has shared files only, by the first of them."""
    versions = file.get("candidates") or [file.get("version")]
    return {
        "name": file.get("component") or file["name_key"],
        "versions": {version: 1 for version in versions if version},
        "purl": file.get("purl"),
        "licenses": file.get("licenses"),
        "files": [file],
    }


def _in_sbom(files: MatchFiles) -> set[str]:
    """Every library of the engine's SBOM, and every name that is declared there. The
    engine puts in nothing of those."""
    return {
        library_key(component.get("name"))
        for component in _components(files.sbom)
        if isinstance(component, dict)
    }


def _put_in(files: MatchFiles, changes: Changes) -> list[dict[str, Any]]:
    """What the engine puts into its SBOM for the decisions."""
    missing = changes.accepted - _in_sbom(files)
    if not missing:
        return []
    groups: dict[str, Mapping[str, Any]] = {}
    shared: dict[str, Mapping[str, Any]] = {}
    for item in files.queue:
        if item.get("kind") == ITEM_GROUP:
            groups[library_key(item.get("name_key"))] = item
            continue
        for file in item["files"]:
            shared.setdefault(library_key(file["name_key"]), file)
    return [
        _of_item(groups[library] if library in groups else _of_file(shared[library]))
        for library in sorted(missing)
    ]


def put_in(files: MatchFiles, changes: Changes) -> frozenset[str]:
    """The libraries that are there by the decisions alone."""
    return frozenset(library_key(c["name"]) for c in _put_in(files, changes))


def _only_listed(
    files: MatchFiles, listed: Iterable[dict[str, Any]], changes: Changes
) -> list[dict[str, Any]]:
    """Those with a corrected version that only the match's own list has: the SBOM
    keeps one library of a package URL, and now theirs is another."""
    there = _in_sbom(files)
    return [
        component
        for component in listed
        if (key := library_key(component.get("name"))) in changes.versions and key not in there
    ]


def libraries_with(files: MatchFiles, changes: Changes) -> tuple[MatchedLibrary, ...]:
    """What the scan would have stored of the match with the decisions."""

    def stays(name: Any) -> bool:
        return library_key(name) not in changes.gone

    added = _put_in(files, changes)
    listed = [_corrected(c, changes) for c in files.listed if stays(c.get("name"))]
    kept: list[Any] = []
    left_out: list[dict[str, Any]] = []
    for component in _components(files.stored):
        if not is_matched(component):
            kept.append(component)
        elif stays(component.get("name")):
            kept.append(_corrected(component, changes))
        else:
            left_out.append(component)
    kept += added
    kept += _only_listed(files, listed, changes)
    kept += _in_their_place(left_out, kept, listed)
    answers = files.answers
    if answers is not None:
        answers = {
            path: [m for m in matches if not isinstance(m, dict) or stays(answered_name(m))]
            if isinstance(matches, list)
            else matches
            for path, matches in answers.items()
        }
    declared, libraries = split_matched({**files.stored, "components": kept})
    return complete_libraries(libraries, [*listed, *added], answers, declared, files.names)


def chosen_sbom(
    files: MatchFiles, reviewed: dict[str, Any], changes: Changes
) -> dict[str, Any]:
    """The engine's SBOM with the decisions, as the scan has the components of it. The
    same object when the engine's own is.

    Two things are not in the engine's: the libraries that take the place of one that
    goes (:func:`_in_their_place`), and a version in the package URL of what the
    decisions put in or corrected. Trivy reads the version there, so a later look for
    new vulnerabilities finds what the scan has."""
    listed = [
        _corrected(c, changes)
        for c in files.listed
        if library_key(c.get("name")) not in changes.gone
    ]
    left_out = [
        c
        for c in _components(files.sbom)
        if isinstance(c, dict)
        and is_matched(c)
        and library_key(c.get("name")) in changes.gone
    ]
    kept = [*_components(reviewed), *_only_listed(files, listed, changes)]
    kept += _in_their_place(left_out, kept, listed)
    changed = changes.versions.keys() | put_in(files, changes)
    components = [
        {**c, "purl": _purl_pinned_to_version(c["purl"], str(c.get("version") or ""))}
        if isinstance(c, dict)
        and is_matched(c)
        and isinstance(c.get("purl"), str)
        and library_key(c.get("name")) in changed
        else c
        for c in kept
    ]
    return reviewed if components == _components(reviewed) else {
        **reviewed,
        "components": components,
    }


def _tally(components: Iterable[Any]) -> Counter[tuple[Any, ...]]:
    return Counter(
        (
            is_matched(component),
            component.get("name"),
            component.get("version"),
            component.get("purl"),
        )
        for component in components
        if isinstance(component, dict)
    )


def engine_agrees(
    files: MatchFiles, reviewed: dict[str, Any] | None, changes: Changes
) -> bool:
    """Whether the engine did to its SBOM what the decisions say and nothing else.
    ``reviewed`` is ``None`` when it had nothing to change."""
    expected = [
        _corrected(component, changes) if is_matched(component) else component
        for component in _components(files.sbom)
        if isinstance(component, dict)
        and not (is_matched(component) and library_key(component.get("name")) in changes.gone)
    ]
    found = files.sbom if reviewed is None else reviewed
    return _tally(_components(found)) == _tally([*expected, *_put_in(files, changes)])


def _excluded_packages(sbom: Mapping[str, Any]) -> frozenset[str]:
    """The declared packages the gate can leave out (``services.dependency_scope``)
    when no match speaks for them."""
    scopes: dict[str, set[Any]] = {}
    for component in sbom_component_walk.iter_components(_components(sbom)):
        purl = component.get("purl")
        if isinstance(purl, str) and not is_matched(component):
            scopes.setdefault(sanitize_jsonb_text(purl), set()).add(component.get("scope"))
    return frozenset(
        purl
        for purl, found in scopes.items()
        if purl.startswith(EXEMPT_PURL_PREFIX) and found == {EXCLUDED_SCOPE}
    )


def _replaced(
    library: MatchedLibrary, before: Iterable[MatchedLibrary], changes: Changes
) -> list[str]:
    """The package URLs that a library with a corrected version had before."""
    own = {library_key(name) for name in (library.name, *(x.name for x in library.also))}
    corrected = own & changes.versions.keys()
    address = library.declared_purl or library.purl_with_version
    return sorted(
        {
            other.purl_with_version
            for other in before
            if other.declared_purl is None
            and corrected & {library_key(x) for x in (other.name, *(y.name for y in other.also))}
        }
        - {address}
    ) if corrected else []


def entries_of(
    files: MatchFiles,
    libraries: Iterable[MatchedLibrary],
    carried: Iterable[dict[str, Any]],
    changes: Changes = Changes(),  # noqa: B008 - frozen
    before: Collection[MatchedLibrary] = (),
) -> list[dict[str, Any]]:
    """The libraries as a bundle keeps them (``services.source_match_effect``).
    ``before`` are those without a decision."""
    excluded = _excluded_packages(files.stored)

    def marks(library: MatchedLibrary) -> dict[str, Any]:
        names = {library_key(name) for name in (library.name, *(x.name for x in library.also))}
        replaces = _replaced(library, before, changes)
        return {
            **({"reviewed": True} if names & changes.reviewed else {}),
            **({"replaces": replaces} if replaces else {}),
        }

    return [
        *(
            {
                **marks(library),
                "purl": library.declared_purl or library.purl_with_version,
                "name": library.name,
                "version": library.version,
                "licenses": list(library.all_licenses),
                "also": [asdict(other) for other in library.also],
                "absent": library.absent,
                "declared": library.declared_purl is not None,
                "counts": library.licenses_count,
                "excluded_scope": library.declared_purl in excluded,
            }
            for library in libraries
        ),
        *carried,
    ]


def carried_without(
    carried: Iterable[dict[str, Any]],
    gone: Collection[str],
    before: Iterable[MatchedLibrary],
    digests: Mapping[str, str],
    waiting: Collection[str] | None = (),
) -> list[dict[str, Any]]:
    """The carried evidence that stays. One goes only where the decisions are about
    exactly that: the same files and address, and for each library it stands for the
    same version and no licence more.

    What is there by earlier decisions alone (``put_in``) stays for as long as the
    decision that says so is ``waiting``. Without it, it was taken back, and applied
    it is a library of the scan. ``None``: there are no decisions to go by."""
    libraries = list(before)

    def covers(library: MatchedLibrary, item: dict[str, Any]) -> bool:
        """Whether the library is all that the evidence stands for."""
        if item["purl"] not in (library.purl_with_version, library.declared_purl):
            return False
        now: dict[tuple[str, str | None], set[str]] = {}
        all_of_it: tuple[MatchedLibrary | SameAddress, ...] = (library, *library.also)
        for own in all_of_it:
            now.setdefault((library_key(own.name), _stored(own.version)), set()).update(
                map(storable_text, own.licenses)
            )
        also = item.get("also", ())
        parts = [(library_key(part["name"]), part.get("version")) for part in (item, *also)]
        return (
            all(part in now for part in parts)
            and all(
                set(part["licenses"]) <= now[key]
                for part, key in zip(also, parts[1:], strict=True)
            )
            # Those of the first are of all of them together.
            and set(item["licenses"]) <= set().union(*(now[part] for part in parts))
        )

    def decided(item: dict[str, Any]) -> bool:
        if waiting is not None and item.get("put_in") and not set(item["put_in"]) & set(waiting):
            return True
        parts = [item, *item.get("also", ())]
        return (
            {library_key(part["name"]) for part in parts} <= set(gone)
            and all(
                part.get("files_sha256") is not None
                and part["files_sha256"] == digests.get(library_key(part["name"]))
                for part in parts
            )
            and any(covers(library, item) for library in libraries)
        )

    return [item for item in carried if not decided(item)]


__all__ = [
    "MATCHED_PROPERTY",
    "MatchFiles",
    "carried_without",
    "chosen_sbom",
    "engine_agrees",
    "entries_of",
    "libraries_with",
    "library_key",
    "put_in",
    "read_files",
]
