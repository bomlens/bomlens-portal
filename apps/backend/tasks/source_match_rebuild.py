# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The libraries of a source match without those that decisions took out.

The engine's ``apply`` knows the components of its SBOM only. Portal stores more
of a match than that (:mod:`tasks.source_match_result`): what the SBOM lost for
having another's package URL, the licences of a match on a declared package, and
libraries a declared package's name hides. So the scan's own steps run once more
on the engine's files, with the undecided libraries only, before any two of them
are joined.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from integrations.bomlens.contract import (
    ROLE_SBOM_CYCLONEDX,
    BomLensContractError,
    load_manifest,
    read_output,
    storable_text,
)
from services import sbom_component_walk
from services.dependency_scope import EXCLUDED_SCOPE, EXEMPT_PURL_PREFIX
from services.purl_build import purl_without_version
from services.sbom_conformance import sanitize_jsonb_text
from services.source_match import SameAddress
from tasks.bomlens_result import sbom_for_persistence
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
    )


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


def libraries_without(files: MatchFiles, gone: Collection[str]) -> tuple[MatchedLibrary, ...]:
    """What the scan would have stored of the match without the libraries ``gone``
    (:func:`library_key`)."""

    def stays(name: Any) -> bool:
        return library_key(name) not in gone

    listed = [c for c in files.listed if stays(c.get("name"))]
    kept: list[Any] = []
    left_out: list[dict[str, Any]] = []
    for component in _components(files.stored):
        if is_matched(component) and not stays(component.get("name")):
            left_out.append(component)
        else:
            kept.append(component)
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
    return complete_libraries(libraries, listed, answers, declared, files.names)


def chosen_sbom(
    files: MatchFiles, reviewed: dict[str, Any], gone: Collection[str]
) -> dict[str, Any]:
    """The engine's SBOM without the libraries ``gone``, with those that take the
    place of one (:func:`_in_their_place`): the scan has them as components. The same
    object when there is none."""
    listed = [c for c in files.listed if library_key(c.get("name")) not in gone]
    kept = _components(reviewed)
    left_out = [
        c
        for c in _components(files.sbom)
        if isinstance(c, dict) and is_matched(c) and library_key(c.get("name")) in gone
    ]
    placed = _in_their_place(left_out, kept, listed)
    return {**reviewed, "components": [*kept, *placed]} if placed else reviewed


def _tally(sbom: Mapping[str, Any], gone: Collection[str] = ()) -> Counter[tuple[Any, ...]]:
    return Counter(
        (
            is_matched(component),
            component.get("name"),
            component.get("version"),
            component.get("purl"),
        )
        for component in _components(sbom)
        if isinstance(component, dict)
        and not (is_matched(component) and library_key(component.get("name")) in gone)
    )


def engine_agrees(
    sbom: dict[str, Any], reviewed: dict[str, Any] | None, gone: Collection[str]
) -> bool:
    """Whether the engine left out of its SBOM the libraries ``gone`` and nothing
    else, and kept the others with their versions and package URLs. ``reviewed`` is
    ``None`` when it had nothing to change."""
    return _tally(reviewed if reviewed is not None else sbom) == _tally(sbom, gone)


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


def entries_of(
    files: MatchFiles, libraries: Iterable[MatchedLibrary], carried: Iterable[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The libraries as a bundle keeps them (``services.source_match_effect``)."""
    excluded = _excluded_packages(files.stored)
    return [
        *(
            {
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
) -> list[dict[str, Any]]:
    """The carried evidence that stays. One goes only where the decisions are about
    exactly that: the same files and address, and for each library it stands for the
    same version and no licence more."""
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
    "MatchFiles",
    "carried_without",
    "chosen_sbom",
    "engine_agrees",
    "entries_of",
    "libraries_without",
    "library_key",
    "read_files",
]
