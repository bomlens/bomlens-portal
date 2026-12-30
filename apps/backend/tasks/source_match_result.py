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
import itertools
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

import structlog
from sqlalchemy import select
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
from models import ComponentVersion, ScanComponent
from models.source_match import MATCH_UNVERIFIED, MATCH_VERIFIED, REASON_MERGE_FAILED
from services import sbom_component_walk
from services.dependency_scope import EXCLUDED_SCOPE
from services.eol import eol_catalog
from services.license_expression import ExpressionParseError, fold_expression
from services.license_normalize import normalize_license_name
from services.malicious import malicious_catalog
from services.purl_build import purl_without_version
from services.sbom_conformance import sanitize_jsonb_text
from services.source_match import (
    LeftOut,
    MatchedComponent,
    SameAddress,
    SourceMatchOutcome,
    name_key,
)
from tasks.scan_source import (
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
    _version_key,
)

log = structlog.get_logger("tasks.source_match_result")

#: The engine step that matches. ``vendored-subprojects`` and
#: ``vendored-upstream`` share its Portal stage and ask no service.
MATCH_STEP: Final = "vendored"
_STATUS_PROPERTY: Final = "bomlens:scanoss:status"
_FILES_PROPERTY: Final = "bomlens:scanoss:files"
_IDENTIFIED_BY: Final = "bomlens:identifiedBy"
#: How many files have to agree before the engine lists a library
#: (``SCANOSS_MIN_FILES``, which Portal does not set).
_MIN_FILES: Final = 2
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
    matched_files: int | None = None
    #: The package URL of the same library as the package manager declared it.
    #: The match then added nothing: it is noted on the declared component.
    declared_purl: str | None = None
    #: Its licences. Without any, those of the match count for it.
    declared_licenses: tuple[str, ...] = ()
    #: Other libraries the match gave the same package URL. The SBOM keeps one.
    also: tuple[SameAddress, ...] = ()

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


def _join(left: tuple[str, ...], right: tuple[str, ...], operator: str) -> tuple[str, ...]:
    """Fold an SPDX expression into the operands of its outermost ``AND``."""
    if operator == "AND":
        return left + right
    sides = []
    for side in (left, right):
        if len(side) > 1:
            side = tuple(f"({part})" if " OR " in part else part for part in side)
        text = " AND ".join(side)
        sides.append(f"({text})" if len(side) > 1 else text)
    return (f" {operator} ".join(sides),)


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
    try:
        parts = fold_expression(text, resolve_id=lambda token: (token,), combine=_join)
    except ExpressionParseError:
        parts = (text,)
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


def _licenses(component: dict[str, Any]) -> tuple[str, ...]:
    entries = component.get("licenses")
    found: dict[str, None] = {}
    for entry in entries if isinstance(entries, list) else ():
        if not isinstance(entry, dict):
            continue
        held = entry.get("license")
        held = held if isinstance(held, dict) else {}
        name = held.get("name")
        for value in (
            held.get("id"),
            (normalize_license_name(name) or name) if isinstance(name, str) else None,
            entry.get("expression"),
        ):
            text = storable_text(value) if isinstance(value, str) else ""
            if text:
                found.update(dict.fromkeys(_license_keys(text)))
                break
    return tuple(found)


def _library(component: dict[str, Any]) -> MatchedLibrary:
    name = _text(component.get("name"), _NAME_MAX) or "unknown"
    version = _text(component.get("version"), _VERSION_MAX)
    files = str(next(iter(_properties(component, _FILES_PROPERTY)), ""))
    return MatchedLibrary(
        purl=_purl(component.get("purl"), name),
        name=name,
        version=None if version.lower() in ("", _NO_VERSION) else version,
        licenses=_licenses(component),
        matched_files=int(files) if re.fullmatch(r"[0-9]{1,9}", files) else None,
    )


def split_matched(sbom: dict[str, Any]) -> tuple[dict[str, Any], tuple[MatchedLibrary, ...]]:
    """``sbom`` without what the source match added, and that, one entry per
    stored package URL. ``sbom`` itself when the match added nothing."""
    components = sbom.get("components")
    if not isinstance(components, list) or not any(map(is_matched, components)):
        return sbom, ()
    rest = {**sbom, "components": [c for c in components if not is_matched(c)]}
    declared: dict[tuple[str, str], str] = {}
    licenses: dict[str, tuple[str, ...]] = {}
    licensed: set[str] = set()
    for component in sbom_component_walk.iter_components(rest["components"]):
        purl, version = component.get("purl"), component.get("version")
        if isinstance(purl, str) and isinstance(version, str):
            purl = sanitize_jsonb_text(purl)
            key = (_identity_key(purl_without_version(purl)), _version_key(version))
            declared.setdefault(key, purl)
            licenses[purl] = (*licenses.get(purl, ()), *_licenses(component))
            if _extract_spdx_ids(component):
                licensed.add(purl)
    libraries: dict[str, MatchedLibrary] = {}
    for library in map(_library, filter(is_matched, components)):
        same = libraries.get(library.purl_with_version)
        if same is not None:
            library = replace(same, also=(*same.also, _same_address(library)))
        elif library.version is not None:
            key = (_identity_key(library.purl), _version_key(library.version))
            purl = declared.get(key)
            if purl is not None:
                library = replace(
                    library,
                    declared_purl=purl,
                    declared_licenses=licenses[purl] if purl in licensed else (),
                )
        libraries[library.purl_with_version] = library
    return rest, tuple(libraries.values())


def _same_address(library: MatchedLibrary) -> SameAddress:
    return SameAddress(library.name, library.version, library.licenses)


def with_dropped(
    libraries: tuple[MatchedLibrary, ...], recognised: Iterable[Any]
) -> tuple[MatchedLibrary, ...]:
    """``libraries`` with those the SBOM lost for having the same package URL.

    The engine keeps one component for each package URL. The others are still in
    the match's own list (:func:`recognised_libraries`), and so are their licences.
    """
    found = list(libraries)
    place = {_identity_key(library.purl): n for n, library in enumerate(libraries)}
    known = {name for library in libraries for name in library.names}
    for library in map(_library, recognised):
        n = place.get(_identity_key(library.purl))
        if n is not None and name_key(library.name) not in known:
            found[n] = replace(found[n], also=(*found[n].also, _same_address(library)))
    return tuple(found)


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


def left_out_libraries(
    answers: dict[str, Any], recognised: Iterable[dict[str, Any]]
) -> tuple[LeftOut, ...]:
    """What the service recognised and the engine kept out of the match's list,
    because a declared package has the name.

    The engine removes it from the list itself, so only the answers have it.
    They are grouped as the engine does: by name, from two files on.
    """
    files: dict[str, int] = {}
    groups: dict[str, LeftOut] = {}
    for match in itertools.chain.from_iterable(answers.values()):
        if match.get("id") != "file":
            continue
        purls = match.get("purl")
        name = match.get("component")
        if not isinstance(name, str):
            first = purls[0] if isinstance(purls, list) and purls else ""
            name = re.sub(r"^pkg:[^/]+/", "", str(first or ""))
        name = _text(name, _NAME_MAX)
        if not name:
            continue
        entries = match.get("licenses")
        licenses = _licenses(
            {"licenses": [{"license": e} for e in entries] if isinstance(entries, list) else []}
        )
        key = name_key(name)
        files[key] = files.get(key, 0) + 1
        group = groups.setdefault(key, LeftOut(name))
        groups[key] = replace(
            group, licenses=tuple(dict.fromkeys((*group.licenses, *licenses)))
        )
    listed = {name_key(_library(component).name) for component in recognised}
    return tuple(
        group for key, group in groups.items() if files[key] >= _MIN_FILES and key not in listed
    )


def persist_matched_components(
    session: Session, *, scan_uuid: uuid.UUID, libraries: Iterable[MatchedLibrary]
) -> None:
    """Store what the match added, after the scan's declared components.

    A library the package manager also declared stays one component, with the
    match noted on it.
    """
    stored: list[ComponentVersion] = []
    licensed: dict[uuid.UUID, set[str]] = {}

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
                row.raw_data = {
                    **(row.raw_data if isinstance(row.raw_data, dict) else {}),
                    "fingerprint_match": {
                        "purl": library.purl,
                        "version": library.version,
                        "matched_files": library.matched_files,
                        "licenses": list(library.all_licenses),
                        "differs_from_declared": not library.licenses_count
                        and set(library.all_licenses) != set(library.declared_licenses),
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
                    raw_data={"source": _SCANOSS_SOURCE, "matched_files": library.matched_files},
                )
            )
        store_licenses(component_version.id, library)
        stored.append(component_version)
    session.flush()
    _stamp_catalogs(scan_uuid, stored)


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
        except Exception:  # noqa: BLE001 - enrichment is best-effort
            log.warning(
                "source_match_stamp_failed",
                scan_id=str(scan_uuid),
                catalog=catalog,
                exc_info=True,
            )


def _answers(result: EngineResult, output_dir: Path) -> dict[str, Any] | None:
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


def _unusable_answers(result: EngineResult, output_dir: Path) -> str | None:
    """Why the answers themselves confirm nothing, or ``None`` when they do.

    They hold a list for every file the service was asked about, also for one it
    does not know (``none``). The client keeps an answer without any (``null``,
    ``{}``) as nothing at all, and that reads as if nothing had been found.

    One of several requests answered that way cannot be told: the files of the
    others are there, and nothing says how many there should be.
    """
    if any(output_dir.glob(_IGNORED_ANSWERS)):
        return "service_unavailable"
    answers = _answers(result, output_dir)
    if answers is None:
        return "service_unavailable"
    if not all(map(_is_answer, answers.values())):
        return "service_unavailable"
    # Also a tree without a file worth asking about. Not the service's fault as
    # far as can be told, so not said to be.
    return None if answers else "no_result"


def _unverified_reason(result: EngineResult, output_dir: Path) -> str | None:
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
    return _unusable_answers(result, output_dir)


def _review_count(result: EngineResult, output_dir: Path) -> int | None:
    """How many items a person has to decide on, or ``None`` when there is no
    queue to review. The match counts all the same."""
    output = result.output(ROLE_MATCH_REVIEW_QUEUE)
    if output is None:
        return None
    try:
        items = read_output(output_dir, output).document.get("items")
    except (BomLensContractError, OSError):
        items = None
    if not isinstance(items, list):
        log.warning("source_match_review_queue_unreadable")
        return None
    return sum(1 for item in items if isinstance(item, dict) and item.get("tier") == "decide")


def judge_source_match(
    result: EngineResult,
    output_dir: Path,
    libraries: tuple[MatchedLibrary, ...],
    *,
    generation: int,
    host: str,
) -> SourceMatchOutcome:
    """What the source match of an ended run says.

    ``libraries`` is what is stored of the match (:func:`split_matched`), so that
    the evidence and the components agree. ``generation`` and ``host`` are those
    of the registration it ran under. The caller binds them to get a
    ``tasks.bomlens_result.SourceMatchJudge``.
    """
    reason = _unverified_reason(result, output_dir)
    recognised = recognised_libraries(result, output_dir)
    if reason is None:
        known = {name for library in libraries for name in library.names}
        if any(name_key(_library(item).name) not in known for item in recognised):
            # Neither the library nor another one of its package URL got there.
            reason = REASON_MERGE_FAILED
    if reason is not None:
        return SourceMatchOutcome(
            status=MATCH_UNVERIFIED, reason=reason, generation=generation, host=host
        )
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
                also=library.also,
                declared=library.declared_purl is not None,
            )
            for library in libraries
            # Of a declared component, only what it has by the match alone.
            if library.licenses_count and (library.declared_purl is None or library.all_licenses)
        ),
        left_out=left_out_libraries(_answers(result, output_dir) or {}, recognised),
        review_count=_review_count(result, output_dir),
    )


__all__ = [
    "MATCH_STEP",
    "MatchedLibrary",
    "is_matched",
    "left_out_libraries",
    "judge_source_match",
    "persist_matched_components",
    "recognised_libraries",
    "split_matched",
    "with_dropped",
]
