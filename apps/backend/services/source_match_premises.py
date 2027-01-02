# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which decisions still hold for a source match review, and what they leave out.

The engine checks a group's files. It does not look at the other candidates of a
file, at the package ``declared`` points at, nor at the files a library shares
with others, so Portal compares those with what the decision pinned
(:mod:`services.source_match_decisions`). A decision is used only when both agree.

Decisions that name one library or pin one file depend on each other: where one
does not hold, none of them is used.

No I/O here: the preview works on stored rows, a scan on what it has just read.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from models.source_match import (
    BLOCKED_CANDIDATES_DIFFER,
    DECISION_ADD,
    DECISION_COINCIDENCE,
    DECISION_DECLARED,
    DECISION_ORIGIN,
    DECISION_OURS,
    DECISION_VERSION,
    ITEM_CONTEST,
    ITEM_GROUP,
)

#: Why a decision is not used.
GONE: Final = "gone"
SCOPE: Final = "scope"
BLOCKED: Final = "blocked"
FILES: Final = "files"
CANDIDATES: Final = "candidates"
CONTESTS: Final = "contests"
DECLARED: Final = "declared"
#: A decision it depends on is not used.
DEPENDS: Final = "depends"
#: Followed by the engine's own reason.
ENGINE: Final = "engine_"

_NOT_THE_LIBRARY: Final = (DECISION_OURS, DECISION_COINCIDENCE, DECISION_DECLARED)


@dataclass(frozen=True)
class Item:
    """An item of the review, as far as a decision depends on it."""

    number: str
    kind: str
    candidates: Sequence[dict[str, Any]]
    #: ``[rkey, akey]`` of each file (``services.source_match_items.pins``).
    files: list[list[str]]
    #: One of its files cannot be told from another (``ITEM_BLOCKS``).
    blocked: str | None = None

    @property
    def libraries(self) -> list[str]:
        return [candidate["name_key"] for candidate in self.candidates]


@dataclass(frozen=True)
class Now:
    """The review and scope the decisions are to be used for."""

    items: Mapping[str, Item]
    declared: Sequence[dict[str, Any]]
    scope: dict[str, Any]


def contests_of(items: Iterable[Item]) -> dict[str, list[Item]]:
    """By library, the contests it is a candidate in."""
    found: dict[str, list[Item]] = {}
    for item in items:
        if item.kind == ITEM_CONTEST:
            for library in set(item.libraries):
                found.setdefault(library, []).append(item)
    return found


def declared_packages(
    packages: Iterable[dict[str, Any]], names: Collection[str]
) -> dict[str, list[dict[str, Any]]]:
    """The declared packages of those names, each list in one order."""
    found: dict[str, list[dict[str, Any]]] = {}
    for package in packages:
        if package["name"] in names:
            found.setdefault(package["name"], []).append(package)
    return {
        name: sorted(of_name, key=lambda p: json.dumps(p, sort_keys=True))
        for name, of_name in found.items()
    }


def _pinned_files(entry: Mapping[str, Any]) -> list[list[str]]:
    return sorted([file["key"], file["alt"]] for file in entry["files"])


def _by_number(contests: Iterable[tuple[str, Any, Any]]) -> list[tuple[str, Any, Any]]:
    return sorted(contests, key=lambda contest: contest[0])


def _differs(
    decision: Mapping[str, Any],
    entry: Mapping[str, Any],
    now: Now,
    contests: Mapping[str, list[Item]],
    declared: Mapping[str, list[dict[str, Any]]],
) -> str | None:
    premises = decision["premises"]
    if premises["scope"] != now.scope:
        return SCOPE
    item = now.items.get(decision["item_number"])
    if item is None or item.kind != decision["item_kind"]:
        return GONE
    if item.blocked is not None:
        return BLOCKED
    if sorted(item.files) != _pinned_files(entry):
        return FILES
    if list(item.candidates) != premises["candidates"]:
        return CANDIDATES
    if item.kind == ITEM_GROUP:
        shared = contests.get(item.libraries[0], ())
        if any(c.blocked not in (None, BLOCKED_CANDIDATES_DIFFER) for c in shared):
            return BLOCKED
        if _by_number((c.number, sorted(c.files), list(c.candidates)) for c in shared) != (
            _by_number(
                (c["item_number"], sorted(c["files"]), c["candidates"])
                for c in premises["contests"]
            )
        ):
            return CONTESTS
    named = entry.get("declared_as")
    if named is not None and declared.get(named) != premises["declared"]:
        return DECLARED
    return None


def _ties(
    decision: Mapping[str, Any], entry: Mapping[str, Any], item: Item | None
) -> set[tuple[str, str]]:
    """What connects a decision with others: libraries, then and now, and files."""
    libraries = {c["name_key"] for c in decision["premises"]["candidates"]}
    libraries.update(item.libraries if item is not None else ())
    return {
        *(("library", library) for library in libraries),
        *(("file", file["key"]) for file in entry["files"]),
    }


def _with_dependents(ties: Sequence[set[tuple[str, str]]], broken: Collection[int]) -> set[int]:
    """``broken`` and every place that is connected with one of them."""
    places: dict[tuple[str, str], list[int]] = {}
    for place, own in enumerate(ties):
        for tie in own:
            places.setdefault(tie, []).append(place)
    found = set(broken)
    waiting = list(broken)
    while waiting:
        for tie in ties[waiting.pop()]:
            for place in places.pop(tie, ()):
                if place not in found:
                    found.add(place)
                    waiting.append(place)
    return found


def to_recheck(
    decisions: Sequence[Mapping[str, Any]],
    document: Sequence[Mapping[str, Any]],
    now: Now,
    refused: Mapping[int, str],
) -> dict[int, str]:
    """The decisions that are not used, by their place, and why.

    ``document`` is what the engine reads, entry by entry the same as
    ``decisions``. ``refused`` are the places the engine does not carry.
    """
    contests = contests_of(now.items.values())
    names = {entry["declared_as"] for entry in document if entry.get("declared_as")}
    declared = declared_packages(now.declared, names)
    broken: dict[int, str] = {}
    for place, (decision, entry) in enumerate(zip(decisions, document, strict=True)):
        why = _differs(decision, entry, now, contests, declared)
        if why is None and place in refused:
            why = f"{ENGINE}{refused[place]}"
        if why is not None:
            broken[place] = why
    ties = [
        _ties(decision, entry, now.items.get(decision["item_number"]))
        for decision, entry in zip(decisions, document, strict=True)
    ]
    return {
        place: broken.get(place, DEPENDS) for place in sorted(_with_dependents(ties, broken))
    }


def connected(
    decisions: Sequence[Mapping[str, Any]],
    document: Sequence[Mapping[str, Any]],
    items: Mapping[str, Item],
    places: Iterable[int],
) -> list[list[int]]:
    """``places`` in groups that depend on each other."""
    places = list(places)
    ties = [
        _ties(decisions[place], document[place], items.get(decisions[place]["item_number"]))
        for place in places
    ]
    found: list[list[int]] = []
    seen: set[int] = set()
    for own in range(len(places)):
        if own not in seen:
            group = _with_dependents(ties, {own})
            seen |= group
            found.append(sorted(places[place] for place in group))
    return found


@dataclass(frozen=True)
class Changes:
    """What decisions make of a match, by library."""

    #: Those that go.
    gone: frozenset[str] = frozenset()
    #: The version of those that are another one than the match says.
    versions: Mapping[str, str] = field(default_factory=dict)
    #: Those that are there, also where the engine does not list them.
    accepted: frozenset[str] = frozenset()

    @property
    def reviewed(self) -> frozenset[str]:
        """Those a person has said are there."""
        return self.accepted | self.versions.keys()


def choice_of(candidate: Mapping[str, Any]) -> str:
    """How the engine names a library that claims a file."""
    purls = candidate["purls"]
    return str(purls[0] if purls else candidate["name_key"])


def chosen_candidate(
    candidates: Iterable[Mapping[str, Any]], choice: str | None
) -> Mapping[str, Any] | None:
    """The library ``choice`` names, or ``None`` when it names none or several."""
    found = [c for c in candidates if choice in (c["purls"] or [c["name_key"]])]
    return found[0] if len(found) == 1 else None


#: Strictest first, as the engine compares the candidates of a file (its
#: ``license_class``).
_LICENSE_CLASSES: Final = (
    (2, re.compile("LGPL|MPL|EPL|CDDL|CLASSPATH|GCC-EXCEPTION|LINKING-EXCEPTION")),
    (3, re.compile("GPL|SSPL|EUPL|OSL")),
    (
        1,
        re.compile(
            "MIT|BSD|APACHE|ISC|ZLIB|UNLICENSE|CC0|PYTHON|OPENSSL|BOOST|BSL|X11|WTFPL"
        ),
    ),
)


_CATEGORY_RANKS: Final = {"forbidden": 3, "conditional": 2, "allowed": 1}


def license_rank(licenses: Iterable[str]) -> int:
    """How strict the strictest is: 3 strong copyleft, 2 weak, 1 permissive, 0 unknown.
    One the engine has no class for is as strict as the portal's catalog says. What a
    policy of the organization says is not looked at."""
    return max(map(_rank, licenses), default=0)


def _rank(text: str) -> int:
    # Loaded when it is needed, as elsewhere: the task module is large.
    from tasks.scan_source import _classify_license_category

    return next(
        (rank for rank, known in _LICENSE_CLASSES if known.search(text.upper())),
        _CATEGORY_RANKS.get(_classify_license_category(text), 0),
    )


def unranked(candidate: Mapping[str, Any]) -> bool:
    """Whether nobody can say how strict its licences are: it names none, or one that
    is in no catalog."""
    licenses = candidate["licenses"]
    return not licenses or any(_rank(text) == 0 for text in licenses)


def weaker_than_another(
    candidate: Mapping[str, Any], candidates: Iterable[Mapping[str, Any]]
) -> bool:
    """Whether another library that claims the file has stricter licences. Of one whose
    licences are not known that cannot be said (:func:`unranked`)."""
    own = license_rank(candidate["licenses"])
    return own > 0 and any(license_rank(other["licenses"]) > own for other in candidates)


def accepted_library(
    decision: str, candidates: Sequence[Mapping[str, Any]], choice: str | None
) -> str | None:
    """The library that is there by the decision, whether or not the engine lists it."""
    if decision == DECISION_ADD:
        return str(candidates[0]["name_key"])
    chosen = chosen_candidate(candidates, choice) if decision == DECISION_ORIGIN else None
    return None if chosen is None else str(chosen["name_key"])


def changes_of(items: Iterable[Item], decided: Mapping[str, Mapping[str, Any]]) -> Changes:
    """What the decisions change. ``decided`` has the entry of the document for the
    number of each item there is a decision about.

    A library goes when the decisions say so of all its files. The engine leaves out
    a library whose group is decided, also while files it shares with others wait.
    Here those have to be decided too: each of them may be its only honest evidence,
    and nobody has looked at it.
    """
    items = list(items)
    contests = contests_of(items)
    groups = {item.libraries[0]: item for item in items if item.kind == ITEM_GROUP}
    entries = {item.number: decided.get(item.number) for item in items}
    accepted: dict[str, str | None] = {}
    for item in items:
        if (entry := entries[item.number]) is not None:
            library = accepted_library(entry["decision"], item.candidates, entry.get("choice"))
            # A choice that names none of them decides nothing.
            if library is not None or entry["decision"] != DECISION_ORIGIN:
                accepted[item.number] = library

    def refused(library: str) -> bool:
        """Whether its own files are decided, and are not it."""
        if library not in groups:
            return True
        entry = entries[groups[library].number]
        return entry is not None and entry["decision"] in _NOT_THE_LIBRARY

    return Changes(
        gone=frozenset(
            library
            for library in {*groups, *contests}
            if refused(library)
            and all(
                contest.number in accepted and accepted[contest.number] != library
                for contest in contests.get(library, ())
            )
        ),
        versions={
            library: str(entry["version"])
            for library, item in groups.items()
            if (entry := entries[item.number]) is not None
            and entry["decision"] == DECISION_VERSION
        },
        accepted=frozenset(library for library in accepted.values() if library is not None),
    )


__all__ = [
    "BLOCKED",
    "CANDIDATES",
    "CONTESTS",
    "DECLARED",
    "DEPENDS",
    "ENGINE",
    "FILES",
    "GONE",
    "SCOPE",
    "Changes",
    "Item",
    "Now",
    "accepted_library",
    "changes_of",
    "choice_of",
    "chosen_candidate",
    "connected",
    "contests_of",
    "declared_packages",
    "license_rank",
    "to_recheck",
    "weaker_than_another",
]
