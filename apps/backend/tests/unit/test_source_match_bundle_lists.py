# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a preview lists of its libraries and decisions."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from services.source_match_premises import license_rank, unranked, weaker_than_another
from services.source_match_queue import (
    _all_compared,
    _already_declared,
    _compared,
    _marked,
)

MATCH = Path(__file__).parents[1] / "fixtures" / "bomlens-match"
RANKS = {"unknown": 0, "permissive": 1, "weak": 2, "strong": 3}


def _library(name: str, version: str | None = None, **values: Any) -> dict[str, Any]:
    purl = f"pkg:github/acme/{name}" + (f"@{version}" if version else "")
    return {"purl": purl, "name": name, "version": version, "licenses": ["MIT"], **values}


def _shown(found: dict[str, list[dict[str, Any]]]) -> dict[str, list[tuple[str, str | None]]]:
    return {name: [(x["name"], x["version"]) for x in of] for name, of in found.items()}


def test_a_library_leaves_joins_or_gets_another_version() -> None:
    before = [_library("a", "1"), _library("b", "1"), _library("c", "1")]
    after = [
        _library("a", "1"),
        _library("b", "2", replaces=["pkg:github/acme/b@1"]),
        _library("d", "4"),
    ]
    found = _compared(before, after)
    assert _shown(found) == {
        "removed": [("c", "1")],
        "added": [("d", "4")],
        "changed": [("b", "2")],
    }
    assert found["changed"][0]["previous_version"] == "1"


def test_another_version_without_another_address() -> None:
    before = [_library("a", None)]
    after = [{**_library("a", None), "version": "2"}]
    found = _compared(before, after)
    assert _shown(found) == {"removed": [], "added": [], "changed": [("a", "2")]}
    assert found["changed"][0]["previous_version"] is None


def test_what_shared_the_address_is_no_earlier_version() -> None:
    """``b`` was at the address of ``a``, and only ``a`` was corrected."""
    shared = {"name": "b", "version": "1", "licenses": ["GPL-3.0-only"]}
    before = [_library("a", "1", also=[shared])]
    after = [
        _library("a", "2", replaces=["pkg:github/acme/a@1"]),
        {**_library("b", "1"), "purl": "pkg:github/acme/a@1"},
    ]
    assert _shown(_compared(before, after)) == {
        "removed": [],
        "added": [],
        "changed": [("a", "2")],
    }


def _all(
    before: list[dict[str, Any]], base: list[dict[str, Any]], after: list[dict[str, Any]]
) -> dict[str, list[tuple[str, str | None]]]:
    return _shown(_all_compared(before, base, after))


def _moved(to: str) -> dict[str, Any]:
    return _library("a", to, replaces=["pkg:github/acme/a@1"])


NONE: dict[str, list[Any]] = {"removed": [], "added": [], "changed": []}


def test_what_is_taken_back_is_compared_with_what_is_in_force() -> None:
    a, b = _library("a", "1"), _library("b", "1")
    # Put in, out, or in another version until now.
    assert _all([a], [a, b], [a]) == {**NONE, "removed": [("b", "1")]}
    assert _all([a, b], [a], [a, b]) == {**NONE, "added": [("b", "1")]}
    assert _all([a], [_moved("2")], [a]) == {**NONE, "changed": [("a", "1")]}
    [entry] = _all_compared([a], [_moved("2")], [a])["changed"]
    assert entry["previous_version"] == "2"


def test_what_stays_decided_is_listed_as_before_and_once() -> None:
    a, b = _library("a", "1"), _library("b", "1")
    assert _all([a], [a, b], [a, b]) == {**NONE, "added": [("b", "1")]}
    assert _all([a, b], [a], [a]) == {**NONE, "removed": [("b", "1")]}
    for base in ([a], [_moved("2")], [_moved("3")], []):
        assert _all([a], base, [_moved("3")]) == {**NONE, "changed": [("a", "3")]}
        assert _all([a], base, []) == {**NONE, "removed": [("a", "1")]}
    # Without decisions in force the two are the same.
    assert _all([a], [a], [b]) == {**NONE, "removed": [("a", "1")], "added": [("b", "1")]}


def test_the_declared_libraries() -> None:
    libraries = [
        _library("Declared", declared=True, also=[_library("Beside")]),
        _library("named", absent="name_declared"),
        _library("lost", absent="unknown"),
        _library("matched", declared=False),
    ]
    assert _already_declared(libraries) == {"declared", "beside", "named"}


def _candidate(name: str, *licenses: str) -> dict[str, Any]:
    return {
        "name_key": name,
        "purls": [f"pkg:github/acme/{name}"],
        "versions": ["1", "2"],
        "licenses": list(licenses),
    }


STRICT, LIGHT = _candidate("strict", "GPL-3.0-only"), _candidate("light", "MIT")
NAMELESS = _candidate("nameless")


def _entry(decision: str, **values: Any) -> dict[str, Any]:
    return {"decision": decision, "version": None, "choice": None, **values}


@pytest.mark.parametrize(
    ("entry", "candidates", "marks"),
    [
        (_entry("version", version="2"), [LIGHT], set()),
        (_entry("version", version="3"), [LIGHT], {"unlisted_version"}),
        (_entry("add"), [STRICT], {"already_declared"}),
        (_entry("version", version="1"), [STRICT], {"already_declared"}),
        (_entry("origin", choice=LIGHT["purls"][0]), [STRICT, LIGHT], {"weaker_choice"}),
        (_entry("origin", choice=STRICT["purls"][0]), [STRICT, LIGHT], {"already_declared"}),
        (_entry("origin", choice=NAMELESS["purls"][0]), [STRICT, NAMELESS], {"unranked_choice"}),
        (_entry("origin", choice=LIGHT["purls"][0]), [LIGHT, NAMELESS], {"unranked_choice"}),
        (_entry("add"), [NAMELESS], set()),
        (_entry("ours"), [], set()),
    ],
)
def test_what_a_decision_is_marked_with(
    entry: dict[str, Any], candidates: list[dict[str, Any]], marks: set[str]
) -> None:
    found = _marked(entry, candidates, {"strict"})
    names = ("unlisted_version", "weaker_choice", "unranked_choice", "already_declared")
    assert {name for name in names if found[name]} == marks
    assert all(type(found[name]) is bool for name in names)


def _classed(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        if "class" in value and "licenses" in value:
            yield value
        for part in value.values():
            yield from _classed(part)
    elif isinstance(value, list):
        for part in value:
            yield from _classed(part)


def test_the_engine_ranks_the_licences_alike() -> None:
    found = [
        entry
        for path in sorted(MATCH.glob("*/*_vendored_review.json"))
        for entry in _classed(json.loads(path.read_text("utf-8")))
    ]
    assert len({entry["class"] for entry in found}) > 1
    for entry in found:
        assert license_rank(entry["licenses"]) == RANKS[entry["class"]], entry["licenses"]


@pytest.mark.parametrize(
    ("licenses", "rank"),
    [
        ([], 0),
        (["Something else"], 0),
        (["MIT"], 1),
        (["Something else", "apache-2.0"], 1),
        (["LGPL-2.1-only", "MIT"], 2),
        (["GPL-2.0-only WITH Classpath-exception-2.0"], 2),
        (["MPL-2.0", "AGPL-3.0-only"], 3),
        # The engine has no class for these, and the portal's catalog has.
        (["BUSL-1.1"], 3),
        (["CC-BY-NC-4.0"], 3),
    ],
)
def test_how_strict_licences_are(licenses: list[str], rank: int) -> None:
    assert license_rank(licenses) == rank


def test_as_strict_as_another_is_not_weaker() -> None:
    other = _candidate("other", "GPL-2.0-only")
    assert not weaker_than_another(STRICT, [STRICT, other, LIGHT])
    assert weaker_than_another(LIGHT, [LIGHT, _candidate("weak", "MPL-2.0")])
    assert weaker_than_another(LIGHT, [LIGHT, _candidate("source", "BUSL-1.1")])


def test_licences_that_are_not_known_are_not_compared() -> None:
    other = _candidate("other", "Something else")
    for candidate in (NAMELESS, other):
        assert not weaker_than_another(candidate, [candidate, LIGHT, STRICT])
        assert not weaker_than_another(LIGHT, [candidate, LIGHT])
        assert unranked(candidate)
    assert unranked(_candidate("both", "MIT", "Something else"))
    assert not unranked(LIGHT) and not unranked(_candidate("source", "CC-BY-NC-4.0"))


def test_a_declared_package_does_not_leave_with_its_match() -> None:
    declared = _library("a", "1", declared=True)
    hidden = _library("b", "1", absent="name_declared")
    copied = _library("c", "1", declared=False, absent=None)

    found = _compared([declared, hidden, copied], [])

    assert _shown(found) == {"removed": [("c", "1")], "added": [], "changed": []}
    assert _shown(_all_compared([declared], [declared], []))["removed"] == []
