# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Read and store what a BomLens source match found.

The engine merges the open source it recognised by its files into the run's
SBOM. Those components are not stored like the ones a package manager declared:

* The licences a match lists all apply. A declared list is a choice, and is
  stored joined with ``OR``; a match stored that way would pass a component that
  is MIT and GPL. Each licence is stored on its own, as the in-process
  fingerprint stage does.
* The match names a library without a version and gives the version beside it.
  The stored package URL carries the version, or every version of the library
  would share one row.

:func:`split_matched` is the one place that decides what a match added and under
which package URL. Both the stored rows (:func:`persist_matched_components`) and
the outcome kept with the scan (:func:`judge_source_match`) come from it.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from core.config import eol_enabled, malicious_enabled
from integrations.bomlens.contract import (
    ROLE_MATCH_REVIEW_QUEUE,
    ROLE_VENDORED_CYCLONEDX,
    ROLE_VENDORED_RAW,
    BomLensContractError,
    EngineResult,
    read_output,
    storable_text,
)
from models import ComponentVersion, LicenseFinding, ScanComponent
from models.source_match import (
    MATCH_UNVERIFIED,
    MATCH_VERIFIED,
    REASON_MERGE_FAILED,
    REVIEW_TOO_LARGE,
    REVIEW_UNREADABLE,
    TIER_DECIDE,
)
from services import sbom_component_walk
from services.dependency_scope import EXCLUDED_SCOPE
from services.eol import eol_catalog
from services.license_expression import and_operands, fold_expression
from services.malicious import malicious_catalog
from services.purl_build import purl_without_version
from services.sbom_conformance import sanitize_jsonb_text
from services.source_match import (
    AlsoDeclared,
    LeftOut,
    MatchedComponent,
    SameAddress,
    SourceMatchOutcome,
    licenses_cover,
    name_key,
)
from services.source_match_items import (
    ReviewItems,
    file_size_in,
    library_digests,
    read_items,
)
from tasks.scan_source import (
    _LICENSE_CATEGORY_DEFAULTS,
    _SCANOSS_SOURCE,
    _SPDX_ID_MAX_LENGTH,
    _classify_license_category,
    _extract_spdx_ids,
    _get_or_create_component,
    _get_or_create_component_version,
    _identity_key,
    _persist_vendored_licenses,
    _purl_package_type,
    _purl_pinned_to_version,
    _read_license_name,
    _version_key,
)

log = structlog.get_logger("tasks.source_match_result")

#: Of a review queue whose items are stored. The match counts over it too.
MAX_QUEUE_BYTES: Final = 32 * 1024 * 1024

#: The engine step that matches. ``vendored-subprojects`` and
#: ``vendored-upstream`` share its Portal stage and ask no service.
MATCH_STEP: Final = "vendored"
#: Of an item of the review: whole files match, and no library of it is in the SBOM.
REASON_NOT_IN_SBOM: Final = "not_in_sbom"
_TIER_AUTO: Final = "auto"
_STATUS_PROPERTY: Final = "bomlens:scanoss:status"
_FILES_PROPERTY: Final = "bomlens:scanoss:files"
_IDENTIFIED_BY: Final = "bomlens:identifiedBy"
#: How many files have to agree before the engine lists a library
#: (``SCANOSS_MIN_FILES``, which Portal does not set).
_MIN_FILES: Final = 2
#: Why a library the service named is nowhere (:attr:`MatchedLibrary.absent`).
ABSENT_NAME_DECLARED: Final = "name_declared"
ABSENT_UNKNOWN: Final = "unknown"
#: What the engine's match client leaves in the output folder for an answer that
#: is not JSON (a proxy's page, say). It then goes on without that answer, and
#: the result reads as if the service knew none of the files it was asked about.
_IGNORED_ANSWERS: Final = "bad_json-*"
#: What the service can say about a file: not known, known, or partly known.
_ANSWER_IDS: Final = ("none", "file", "snippet")

#: What a component without a version is stored as (the in-process stage's word).
_NO_VERSION: Final = "unknown"
_NAME_MAX: Final = 512
_VERSION_MAX: Final = 255


@dataclass(frozen=True)
class MatchedLibrary:
    """One library a source match recognised."""

    #: As the match gave it, without a version.
    purl: str
    name: str
    version: str | None
    licenses: tuple[str, ...]
    #: How many entries they were in, those of ``also`` included.
    license_entries: int = 0
    matched_files: int | None = None
    #: The package URL of the same library as the package manager declared it.
    #: The match then added nothing: it is noted on the declared component.
    declared_purl: str | None = None
    #: Its licences as stored. Without any, those of the match count for it.
    declared_licenses: tuple[str, ...] = ()
    #: The names it was declared with that nobody could read. Not stored.
    declared_unread: tuple[str, ...] = ()
    #: Other libraries the match gave the same package URL. The SBOM keeps one.
    also: tuple[SameAddress, ...] = ()
    #: Why neither the SBOM nor the match's list has it. ``None`` for one it has.
    absent: str | None = None

    @property
    def all_licenses(self) -> tuple[str, ...]:
        """Every licence that applies: a file of each library is in the source."""
        found = (*self.licenses, *(text for library in self.also for text in library.licenses))
        return tuple(dict.fromkeys(found))

    @property
    def licenses_count(self) -> bool:
        """Whether the match's licences are stored, and not only noted."""
        return self.declared_purl is None or not self.declared_licenses

    @property
    def differs_from_declared(self) -> bool:
        """Whether the match names a licence that the declared ones do not say applies."""
        return not self.licenses_count and not licenses_cover(
            (*self.declared_licenses, *self.declared_unread), self.all_licenses
        )

    @property
    def names(self) -> set[str]:
        return {name_key(self.name), *(name_key(library.name) for library in self.also)}

    @property
    def purl_with_version(self) -> str:
        return _purl_pinned_to_version(self.purl, self.version or _NO_VERSION)


def _properties(holder: Any, name: str) -> list[Any]:
    properties = holder.get("properties") if isinstance(holder, dict) else None
    if not isinstance(properties, list):
        return []
    return [p.get("value") for p in properties if isinstance(p, dict) and p.get("name") == name]


def is_matched(component: Any) -> bool:
    """Whether the source match put ``component`` into the SBOM."""
    return _SCANOSS_SOURCE in _properties(component, _IDENTIFIED_BY)


def _text(value: Any, limit: int) -> str:
    # Cut first and cleaned after: a cut can leave a space at the end.
    return storable_text(value[:limit]) if isinstance(value, str) else ""


def _purl(value: Any, name: str) -> str:
    purl = storable_text(value) if isinstance(value, str) else ""
    if not purl.startswith("pkg:"):
        # Without one it could not be stored, and its licences would be lost.
        return f"pkg:generic/{quote(name, safe='')}"
    # An npm scope as package managers write it. A bare "@" would read as the
    # start of the version.
    return re.sub(r"^pkg:npm/@", "pkg:npm/%40", purl)


def _license_keys(text: str) -> tuple[str, ...]:
    """``text`` as it fits the licence catalog.

    Licences that all apply are stored one by one when the expression as a whole
    is too long. A part that still is counts as the forbidden licences in it when
    it is forbidden as a whole, and as the conditional ones when it is that. Any
    other keeps a name of its own, in a form no policy can read as a licence or a
    choice.
    """
    if len(text) <= _SPDX_ID_MAX_LENGTH:
        return (text,)
    parts = and_operands(text)
    keys: list[str] = []
    for part in parts:
        category = _classify_license_category(part)
        if len(part) <= _SPDX_ID_MAX_LENGTH:
            keys.append(part)
        elif category in ("forbidden", "conditional"):
            tokens = fold_expression(
                part,
                resolve_id=lambda token: (token,),
                combine=lambda left, right, _operator: left + right,
            )
            keys.extend(t for t in tokens if _classify_license_category(t) == category)
        else:
            slug = re.sub(r"[^A-Za-z0-9.]+", "-", part).strip("-")[:40]
            digest = hashlib.sha256(part.encode()).hexdigest()[:8]
            keys.append(f"LicenseRef-{slug}-{digest}")
    return tuple(keys)


def _license_entries(component: dict[str, Any]) -> list[tuple[tuple[str, ...], tuple[str, ...]]]:
    """The licences of each entry that names any, as they are stored, and of them
    the name that holds one nobody could read."""
    entries = component.get("licenses")
    found: list[tuple[tuple[str, ...], tuple[str, ...]]] = []
    for entry in entries if isinstance(entries, list) else ():
        if not isinstance(entry, dict):
            continue
        held = entry.get("license")
        held = held if isinstance(held, dict) else {}
        name = held.get("name")
        read = _read_license_name(name, component.get("purl")) if isinstance(name, str) else None
        ids = read.ids if read is not None else []
        unread = [name] if read is not None and (read.unread or not ids) else []
        for values, open_names in (
            ([held.get("id")], []),
            ([*ids, *unread], unread),
            ([entry.get("expression")], []),
        ):
            keys = _keys_of(values)
            if keys:
                found.append((keys, _keys_of(open_names)))
                break
    return found


def _keys_of(values: Iterable[Any]) -> tuple[str, ...]:
    texts = [storable_text(value) for value in values if isinstance(value, str)]
    return tuple(key for text in texts if text for key in _license_keys(text))


#: The licences of the catalog by their id in lower case.
_IDS: Final = {spdx_id.casefold(): spdx_id for spdx_id in _LICENSE_CATEGORY_DEFAULTS}


def _names_restricted(name: str) -> bool:
    """Whether ``name`` is a restricted licence or an expression with one, in
    whatever case it is written."""
    text = re.sub(r"[A-Za-z0-9.+-]+", lambda m: _IDS.get(m[0].casefold(), m[0]), name)
    return _classify_license_category(text) in ("conditional", "forbidden")


def _unique(groups: Iterable[Iterable[str]]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(text for group in groups for text in group))


def _library(component: dict[str, Any]) -> MatchedLibrary:
    name = _text(component.get("name"), _NAME_MAX) or "unknown"
    entries = _license_entries(component)
    version = _text(component.get("version"), _VERSION_MAX)
    files = str(next(iter(_properties(component, _FILES_PROPERTY)), ""))
    return MatchedLibrary(
        purl=_purl(component.get("purl"), name),
        name=name,
        version=None if version.lower() in ("", _NO_VERSION) else version,
        licenses=_unique(keys for keys, _ in entries),
        license_entries=len(entries),
        matched_files=int(files) if re.fullmatch(r"[0-9]{1,9}", files) else None,
    )


@dataclass(frozen=True)
class _Declared:
    """What the package managers declared, to find a match in."""

    #: Package URLs by the library and version they name.
    purls: dict[tuple[str, str], str]
    #: The licences the scan stores for each package URL that has any.
    licenses: dict[str, tuple[str, ...]]
    #: The names of licences it cannot store, read as those of a match are, without
    #: the restricted ones. Only for what is shown as different.
    unread: dict[str, tuple[str, ...]]

    @classmethod
    def of(cls, sbom: dict[str, Any]) -> _Declared:
        purls: dict[tuple[str, str], str] = {}
        licenses: dict[str, tuple[str, ...]] = {}
        unread: dict[str, tuple[str, ...]] = {}
        components = sbom.get("components")
        for component in sbom_component_walk.iter_components(
            components if isinstance(components, list) else []
        ):
            purl, version = component.get("purl"), component.get("version")
            if isinstance(purl, str) and isinstance(version, str):
                purl = sanitize_jsonb_text(purl)
                key = (_identity_key(purl_without_version(purl)), _version_key(version))
                purls.setdefault(key, purl)
                stored = tuple(spdx_id for spdx_id, _ in _extract_spdx_ids(component))
                licenses[purl] = (*licenses.get(purl, ()), *stored)
                names = [
                    name
                    for _, open_names in _license_entries(component)
                    for name in open_names
                    if not _names_restricted(name)
                ]
                unread[purl] = _unique([unread.get(purl, ()), names])
        return cls(purls, licenses, unread)

    def matching(self, library: MatchedLibrary) -> MatchedLibrary:
        """``library`` with the declared component that is the same one, if any."""
        if library.version is None:
            return library
        purl = self.purls.get((_identity_key(library.purl), _version_key(library.version)))
        if purl is None:
            return library
        return replace(
            library,
            declared_purl=purl,
            declared_licenses=self.licenses.get(purl, ()),
            declared_unread=self.unread.get(purl, ()),
        )


def split_matched(sbom: dict[str, Any]) -> tuple[dict[str, Any], tuple[MatchedLibrary, ...]]:
    """``sbom`` without what the source match added, and that, one entry per
    stored package URL. ``sbom`` itself when the match added nothing."""
    components = sbom.get("components")
    if not isinstance(components, list) or not any(map(is_matched, components)):
        return sbom, ()
    rest = {**sbom, "components": [c for c in components if not is_matched(c)]}
    declared = _Declared.of(rest)
    libraries: dict[str, MatchedLibrary] = {}
    for library in map(_library, filter(is_matched, components)):
        same = libraries.get(library.purl_with_version)
        if same is not None:
            library = _joined(same, library)
        else:
            library = declared.matching(library)
        libraries[library.purl_with_version] = library
    return rest, tuple(libraries.values())


def _same_address(library: MatchedLibrary) -> SameAddress:
    return SameAddress(library.name, library.version, library.licenses)


def _with_dropped(
    libraries: Iterable[MatchedLibrary], listed: Iterable[Any], declared: _Declared
) -> dict[str, MatchedLibrary]:
    """``libraries`` with those the SBOM lost for having the same package URL.

    The engine keeps one component for each package URL. The others are still in
    the match's own list, and so are their licences. One of another version is a
    component of its own; of one version, or of none, they are one.
    """
    found = {library.purl_with_version: library for library in libraries}
    place = {_identity_key(library.purl): key for key, library in found.items()}
    known = {name: key for key, library in found.items() for name in library.names}
    for library in map(_library, listed):
        same = known.get(name_key(library.name))
        if same is not None:
            found[same] = _with_licenses_of(found[same], library)
            continue
        key = place.get(_identity_key(library.purl))
        if key is None:
            continue
        if library.version is not None and found[key].version is not None:
            key = library.purl_with_version
        _add(found, key, declared.matching(library))
    return found


def _add(found: dict[str, MatchedLibrary], key: str, library: MatchedLibrary) -> None:
    other = found.get(key)
    found[key] = (
        library
        if other is None
        else _joined(other, library)
    )


def _joined(library: MatchedLibrary, other: MatchedLibrary) -> MatchedLibrary:
    return replace(
        library,
        also=(*library.also, _same_address(other)),
        license_entries=library.license_entries + other.license_entries,
    )


def _with_licenses_of(library: MatchedLibrary, listed: MatchedLibrary) -> MatchedLibrary:
    """``library`` with the licences the match's list has for it too. The engine
    puts one licence into the SBOM for a name that lists several."""
    key = name_key(listed.name)
    if name_key(library.name) == key:
        return replace(library, licenses=_unique([library.licenses, listed.licenses]))
    also = (
        replace(other, licenses=_unique([other.licenses, listed.licenses]))
        if name_key(other.name) == key
        else other
        for other in library.also
    )
    return replace(library, also=tuple(also))


def recognised_libraries(result: EngineResult, output_dir: Path) -> list[dict[str, Any]]:
    """The components of the match's own SBOM, before the engine merged it.
    Empty when there is none to read; the verdict says so
    (:func:`judge_source_match`)."""
    output = result.output(ROLE_VENDORED_CYCLONEDX)
    if output is None:
        return []
    try:
        components = read_output(output_dir, output).document.get("components")
    except (BomLensContractError, OSError):
        return []
    if not isinstance(components, list):
        return []
    return [component for component in components if isinstance(component, dict)]


def _most_common(values: Iterable[str]) -> str | None:
    counts = Counter(values)
    return max(counts, key=lambda value: (counts[value], value)) if counts else None


def _answered_purl(match: dict[str, Any]) -> str:
    purls = match.get("purl")
    first = purls[0] if isinstance(purls, list) and purls else None
    return first if isinstance(first, str) else ""


def answered_name(match: dict[str, Any]) -> str:
    """The name of the library an answer is about, as the engine takes it."""
    name = match.get("component")
    return name if isinstance(name, str) else re.sub(r"^pkg:[^/]+/", "", _answered_purl(match))


def _answered_libraries(answers: dict[str, Any] | None) -> list[MatchedLibrary]:
    """The libraries the answers name, put together as the engine does: by name,
    from two files on, with the version and package URL most of them give."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for matches in (answers or {}).values():
        for match in matches if isinstance(matches, list) else ():
            if not isinstance(match, dict) or match.get("id") != "file":
                continue
            purl, name = _answered_purl(match), answered_name(match)
            if not _text(name, _NAME_MAX):
                continue
            version = match.get("version")
            version = version if isinstance(version, str) else ""
            for start in (f"{name}-", f"{name}_"):
                version = version.removeprefix(start)
            groups.setdefault(name_key(_text(name, _NAME_MAX)), []).append(
                {
                    "name": name,
                    "version": re.sub(r"^[vV](?=[0-9])", "", version),
                    "purl": purl,
                    "licenses": match.get("licenses"),
                }
            )
    found: list[MatchedLibrary] = []
    for group in groups.values():
        if len(group) < _MIN_FILES:
            continue
        entries = [e for m in group if isinstance(m["licenses"], list) for e in m["licenses"]]
        found.append(
            _library(
                {
                    "name": group[0]["name"],
                    "version": _most_common(m["version"] for m in group if m["version"]),
                    "purl": _most_common(m["purl"] for m in group if m["purl"]),
                    "licenses": [{"license": entry} for entry in entries],
                }
            )
        )
    return found


def declared_names(sbom: dict[str, Any]) -> list[Any]:
    """The names the engine compares a match with: those of the SBOM's own list,
    not of components inside others."""
    components = sbom.get("components")
    return [
        component.get("name")
        for component in (components if isinstance(components, list) else ())
        if isinstance(component, dict) and not is_matched(component)
    ]


@dataclass(frozen=True)
class MatchedLibraries:
    """What a source match found, read once: what is stored, what the verdict is
    about and what the evidence holds are the same."""

    libraries: tuple[MatchedLibrary, ...] = ()
    #: The components of the match's own SBOM, before the engine merged it.
    listed: tuple[dict[str, Any], ...] = ()
    #: What the service said about each file. ``None`` when that is not there.
    answers: dict[str, Any] | None = None
    #: The review queue as the engine wrote it. ``None`` when nobody can decide.
    queue: dict[str, Any] | None = None
    #: How many items a person has to decide on. ``None`` when there is no queue to
    #: read. The match counts all the same.
    review_count: int | None = None
    #: What there is to decide in it.
    review: ReviewItems = ReviewItems()
    #: By library, of the files it was recognised by.
    digests: Mapping[str, str] = field(default_factory=dict)


def read_matched(
    result: EngineResult,
    output_dir: Path,
    libraries: tuple[MatchedLibrary, ...],
    declared: dict[str, Any],
    names: Iterable[Any],
    source_dir: Path | None = None,
) -> MatchedLibraries:
    """``libraries`` of the SBOM (:func:`split_matched`) with those it lost.

    ``declared`` is the SBOM without the match and ``names`` what the engine
    compared the match with (:func:`declared_names`). It keeps a library that has
    one of those names out of the match's own list too, so only the answers have
    it. When it is the declared package itself, it is one the SBOM has. The
    others are marked with why they are absent. ``source_dir`` is the scanned
    source, for the sizes of the files to review.
    """
    listed = tuple(recognised_libraries(result, output_dir))
    answers = service_answers(result, output_dir)
    queue = _review_queue(result, output_dir)
    review, digests = _review_items(result, queue, source_dir)
    names = tuple(names)
    completed = complete_libraries(libraries, listed, answers, declared, names)
    review, outside = _outside_sbom(review, completed, names)
    count = _review_count(queue)
    return MatchedLibraries(
        completed,
        listed,
        answers,
        None if review.problem else queue,
        None if count is None else count + outside,
        review,
        digests,
    )


def _review_items(
    result: EngineResult, queue: dict[str, Any] | None, source_dir: Path | None
) -> tuple[ReviewItems, dict[str, str]]:
    """The items and the digests made of them. The scan succeeds without either."""
    if queue is None:
        return ReviewItems(), {}
    output = result.output(ROLE_MATCH_REVIEW_QUEUE)
    if output is None or output.bytes > MAX_QUEUE_BYTES:
        return ReviewItems(problem=REVIEW_TOO_LARGE), {}
    try:
        review = read_items(queue, file_size_in(source_dir))
        return review, library_digests(review)
    except SoftTimeLimitExceeded:
        raise
    except Exception as exc:  # noqa: BLE001 - a review must not fail the scan
        log.warning("source_match_items_not_read", error=type(exc).__name__)
        return ReviewItems(problem=REVIEW_UNREADABLE), {}


def _outside_sbom(
    review: ReviewItems, libraries: Iterable[MatchedLibrary], names: Iterable[Any]
) -> tuple[ReviewItems, int]:
    """``review`` with each ``auto`` item of which no library is in the SBOM as
    one to decide about, and how many those are. The engine's ``auto`` says that
    whole files match, not that the library was added: one of a single file is not.
    A declared package of the name is the library too, and ``add`` would do nothing.
    """
    present = {
        storable_text(name_key(name))
        for library in libraries
        if library.absent is None
        for name in library.names
    } | {storable_text(name_key(name)) for name in names if isinstance(name, str)}
    outside = [
        item.tier == _TIER_AUTO and not present & {c["name_key"] for c in item.candidates}
        for item in review.items
    ]
    items = tuple(
        replace(item, tier=TIER_DECIDE, reasons=(*item.reasons, REASON_NOT_IN_SBOM))
        if out
        else item
        for item, out in zip(review.items, outside, strict=True)
    )
    return replace(review, items=items), sum(outside)


def complete_libraries(
    libraries: Iterable[MatchedLibrary],
    listed: Iterable[dict[str, Any]],
    answers: dict[str, Any] | None,
    declared: dict[str, Any],
    names: Iterable[Any],
) -> tuple[MatchedLibrary, ...]:
    """The work of :func:`read_matched`, on what it read."""
    listed = tuple(listed)
    packages = _Declared.of(declared)
    found = _with_dropped(libraries, listed, packages)
    compared = {name_key(_text(name, _NAME_MAX)) for name in names}
    known = {name_key(_library(component).name) for component in listed}
    absent: list[MatchedLibrary] = []
    for library in _answered_libraries(answers):
        key = name_key(library.name)
        if key in known:
            continue
        library = packages.matching(library)
        if key not in compared:
            absent.append(replace(library, absent=ABSENT_UNKNOWN))
        elif library.declared_purl is None:
            absent.append(replace(library, absent=ABSENT_NAME_DECLARED))
        else:
            _add(found, library.purl_with_version, library)
    return (*found.values(), *absent)


def persist_matched_components(
    session: Session,
    *,
    scan_uuid: uuid.UUID,
    libraries: Iterable[MatchedLibrary],
    reviewed: Collection[str] = (),
) -> dict[uuid.UUID, str | None]:
    """Store what the match added, after the scan's declared components.

    A library the package manager also declared stays one component, with the
    match noted on it. ``reviewed`` are the libraries a person has said are there, by
    name in lower case. Returns the scope each of those had
    (:func:`forget_matched_components`).
    """
    noted: dict[uuid.UUID, str | None] = {}
    stored: list[ComponentVersion] = []
    licensed: dict[uuid.UUID, set[str]] = {}

    def is_reviewed(library: MatchedLibrary) -> bool:
        names = (library.name, *(other.name for other in library.also))
        return any(storable_text(name.lower()) in reviewed for name in names)

    def store_licenses(component_version_id: uuid.UUID, library: MatchedLibrary) -> None:
        seen = licensed.setdefault(component_version_id, set())
        sources: list[tuple[tuple[str, ...], tuple[str, str | None] | None]] = [
            (library.licenses, None),
            *((other.licenses, (other.name, other.version)) for other in library.also),
        ]
        for licenses, found_as in sources:
            _persist_vendored_licenses(
                session,
                scan_uuid=scan_uuid,
                component_version_id=component_version_id,
                licenses=[text for text in licenses if text not in seen],
                found_as=found_as,
            )
            seen.update(licenses)

    for library in libraries:
        if library.absent is not None:
            continue
        if library.declared_purl is not None:
            row = session.scalars(
                select(ScanComponent)
                .join(ComponentVersion, ComponentVersion.id == ScanComponent.component_version_id)
                .where(
                    ScanComponent.scan_id == scan_uuid,
                    ComponentVersion.purl_with_version == library.declared_purl,
                )
                .order_by(ScanComponent.dependency_path)
                .limit(1)
            ).first()
            if row is not None:
                noted.setdefault(row.id, row.dependency_scope)
                row.raw_data = {
                    **(row.raw_data if isinstance(row.raw_data, dict) else {}),
                    "fingerprint_match": {
                        "purl": library.purl,
                        "version": library.version,
                        "matched_files": library.matched_files,
                        "licenses": list(library.all_licenses),
                        "differs_from_declared": library.differs_from_declared,
                        **({"reviewed": True} if is_reviewed(library) else {}),
                    },
                }
                if row.dependency_scope == EXCLUDED_SCOPE:
                    # Its files are in the source, whatever the lock file says.
                    row.dependency_scope = None
                if library.licenses_count:
                    store_licenses(row.component_version_id, library)
                continue
        version = library.version or _NO_VERSION
        component_version = _get_or_create_component_version(
            session,
            component=_get_or_create_component(
                session,
                purl=purl_without_version(library.purl),
                name=library.name,
                package_type=_purl_package_type(library.purl)[:32],
            ),
            version=version,
            purl_with_version=library.purl_with_version,
        )
        listed = session.scalar(
            select(ScanComponent.id)
            .where(
                ScanComponent.scan_id == scan_uuid,
                ScanComponent.component_version_id == component_version.id,
            )
            .limit(1)
        )
        if listed is None:
            session.add(
                ScanComponent(
                    scan_id=scan_uuid,
                    component_version_id=component_version.id,
                    direct=False,
                    raw_data={
                        "source": _SCANOSS_SOURCE,
                        "matched_files": library.matched_files,
                        **({"reviewed": True} if is_reviewed(library) else {}),
                    },
                )
            )
        store_licenses(component_version.id, library)
        stored.append(component_version)
    session.flush()
    _stamp_catalogs(scan_uuid, stored)
    return noted


def forget_matched_components(
    session: Session, *, scan_uuid: uuid.UUID, noted: Mapping[uuid.UUID, str | None]
) -> None:
    """Undo :func:`persist_matched_components` of the same scan, but for what it left
    in the catalogue. ``noted`` is what it returned."""
    session.execute(
        delete(LicenseFinding)
        .where(
            LicenseFinding.scan_id == scan_uuid,
            LicenseFinding.raw_data["source"].astext == _SCANOSS_SOURCE,
        )
        .execution_options(synchronize_session=False)
    )
    session.execute(
        delete(ScanComponent)
        .where(
            ScanComponent.scan_id == scan_uuid,
            ScanComponent.raw_data["source"].astext == _SCANOSS_SOURCE,
        )
        .execution_options(synchronize_session=False)
    )
    for component_id, scope in noted.items():
        row = session.get(ScanComponent, component_id)
        if row is not None:
            row.dependency_scope = scope
            data = row.raw_data if isinstance(row.raw_data, dict) else {}
            row.raw_data = {k: v for k, v in data.items() if k != "fingerprint_match"}
    session.flush()


def _stamp_catalogs(scan_uuid: uuid.UUID, stored: list[ComponentVersion]) -> None:
    """The end-of-life and malicious-package verdicts every stored component
    gets. As there, a catalog that cannot answer does not fail the scan, and the
    other one is still asked."""
    now = datetime.now(UTC)

    def stamp_eol() -> None:
        evaluator = eol_catalog.build_evaluator()
        if evaluator is None:
            return
        for row in stored:
            verdict = evaluator.verdict_for(row.purl_with_version, row.version)
            eol_catalog.stamp_component_version(row, verdict, now)

    def stamp_malicious() -> None:
        evaluator = malicious_catalog.build_evaluator()
        if evaluator is None:
            return
        for row in stored:
            purl = row.purl_with_version
            # An unknown version stays flagged, as ``None`` does there.
            verdict = evaluator.verdict_for(purl, malicious_catalog.version_from_purl(purl))
            malicious_catalog.stamp_component_version(row, verdict, now)

    for catalog, enabled, stamp in (
        ("eol", eol_enabled(), stamp_eol),
        ("malicious", malicious_enabled(), stamp_malicious),
    ):
        if not stored or not enabled:
            continue
        try:
            stamp()
        except SoftTimeLimitExceeded:
            raise
        except Exception:  # noqa: BLE001 - enrichment is best-effort
            log.warning(
                "source_match_stamp_failed",
                scan_id=str(scan_uuid),
                catalog=catalog,
                exc_info=True,
            )


def service_answers(result: EngineResult, output_dir: Path) -> dict[str, Any] | None:
    """What the service said about each file, as the engine kept it."""
    output = result.output(ROLE_VENDORED_RAW)
    if output is None:
        return None
    try:
        return read_output(output_dir, output).document
    except (BomLensContractError, OSError):
        return None


def _is_answer(value: Any) -> bool:
    """Whether ``value`` is what the service says about one file."""
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, dict) and item.get("id") in _ANSWER_IDS for item in value)
    )


def _unusable_answers(answers: dict[str, Any] | None, output_dir: Path) -> str | None:
    """Why the answers themselves confirm nothing, or ``None`` when they do.

    They hold a list for every file the service was asked about, also for one it
    does not know (``none``). The client keeps an answer without any (``null``,
    ``{}``) as nothing at all, and that reads as if nothing had been found.

    One of several requests answered that way cannot be told: the files of the
    others are there, and nothing says how many there should be.
    """
    if any(output_dir.glob(_IGNORED_ANSWERS)):
        return "service_unavailable"
    if answers is None:
        return "service_unavailable"
    if not all(map(_is_answer, answers.values())):
        return "service_unavailable"
    # Also a tree without a file worth asking about. Not the service's fault as
    # far as can be told, so not said to be.
    return None if answers else "no_result"


def _unverified_reason(
    result: EngineResult, output_dir: Path, answers: dict[str, Any] | None
) -> str | None:
    """Why the match is not confirmed, or ``None`` when it is.

    The step alone does not say: when the service does not answer, the engine
    writes an empty result and the step is ``ok``. The status in that result
    does not either: it stays ``matched`` when merging into the SBOM failed.
    """
    step = result.step(MATCH_STEP)
    if step is not None and step.status == "failed":
        return REASON_MERGE_FAILED
    output = result.output(ROLE_VENDORED_CYCLONEDX)
    if step is None or step.status != "ok" or output is None:
        return "no_result"
    try:
        document = read_output(output_dir, output).document
    except (BomLensContractError, OSError):
        return "no_result"
    statuses = _properties(document.get("metadata"), _STATUS_PROPERTY)
    if statuses == ["unavailable"]:
        return "service_unavailable"
    if statuses not in (["matched"], ["no-match"]):
        return "no_result"
    return _unusable_answers(answers, output_dir)


def _review_queue(result: EngineResult, output_dir: Path) -> dict[str, Any] | None:
    output = result.output(ROLE_MATCH_REVIEW_QUEUE)
    if output is None:
        return None
    try:
        document = read_output(output_dir, output).document
    except (BomLensContractError, OSError):
        document = {}
    if not isinstance(document.get("items"), list):
        log.warning("source_match_review_queue_unreadable")
        return None
    return document


def _review_count(queue: dict[str, Any] | None) -> int | None:
    """How many items a person has to decide on, or ``None`` when there is no
    queue to review. The match counts all the same."""
    if queue is None:
        return None
    return sum(
        1 for item in queue["items"] if isinstance(item, dict) and item.get("tier") == "decide"
    )


def _lost(listed: Iterable[dict[str, Any]], libraries: tuple[MatchedLibrary, ...]) -> bool:
    """Whether something the match listed did not get into the SBOM: a library of
    which there is not even another with its package URL, or a licence entry."""
    place = {
        name: number
        for number, library in enumerate(libraries)
        for name in library.names
    }
    entries = {number: library.license_entries for number, library in enumerate(libraries)}
    for item in map(_library, listed):
        number = place.get(name_key(item.name))
        if number is None:
            return True
        entries[number] -= item.license_entries
    return any(left < 0 for left in entries.values())


def judge_source_match(
    result: EngineResult,
    output_dir: Path,
    matched: MatchedLibraries,
    *,
    generation: int,
    host: str,
) -> SourceMatchOutcome:
    """What the source match of an ended run says.

    ``matched`` is what is stored of the match, so that the evidence and the
    components agree. ``generation`` and ``host`` are those
    of the registration it ran under. The caller binds them to get a
    ``tasks.bomlens_result.SourceMatchJudge``.
    """
    libraries = matched.libraries
    reason = _unverified_reason(result, output_dir, matched.answers)
    if reason is None and (
        any(library.absent == ABSENT_UNKNOWN for library in libraries)
        or _lost(matched.listed, libraries)
    ):
        reason = REASON_MERGE_FAILED
    if reason is not None:
        return SourceMatchOutcome(
            status=MATCH_UNVERIFIED, reason=reason, generation=generation, host=host
        )

    return outcome_of(
        libraries,
        matched.digests,
        generation=generation,
        host=host,
        review_count=matched.review_count,
    )


def outcome_of(
    libraries: Iterable[MatchedLibrary],
    digests: Mapping[str, str],
    *,
    generation: int,
    host: str,
    review_count: int | None,
) -> SourceMatchOutcome:
    """A confirmed match that found ``libraries``."""
    libraries = tuple(libraries)

    def files_of(name: str) -> str | None:
        # The engine groups files by the name in lower case.
        return digests.get(name.lower())

    return SourceMatchOutcome(
        status=MATCH_VERIFIED,
        generation=generation,
        host=host,
        components=tuple(
            MatchedComponent(
                purl=library.declared_purl or library.purl_with_version,
                name=library.name,
                version=library.version,
                licenses=library.all_licenses,
                also=tuple(
                    replace(other, files_sha256=files_of(other.name)) for other in library.also
                ),
                declared=library.declared_purl is not None,
                files_sha256=files_of(library.name),
            )
            for library in libraries
            # Of a declared component, only what it has by the match alone.
            if library.absent is None
            and library.licenses_count
            and (library.declared_purl is None or library.all_licenses)
        ),
        left_out=tuple(
            LeftOut(library.name, library.licenses) for library in libraries if library.absent
        ),
        also_declared=tuple(
            AlsoDeclared(
                library.purl_with_version,
                library.name,
                library.all_licenses,
                library.declared_purl,
                counts=library.licenses_count and bool(library.all_licenses),
                declared_unread=library.declared_unread,
            )
            for library in libraries
            if library.declared_purl is not None and library.absent is None
        ),
        review_count=review_count,
    )


__all__ = [
    "MATCH_STEP",
    "MatchedLibraries",
    "MatchedLibrary",
    "complete_libraries",
    "declared_names",
    "is_matched",
    "forget_matched_components",
    "judge_source_match",
    "outcome_of",
    "persist_matched_components",
    "read_matched",
    "split_matched",
]
